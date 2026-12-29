package explain_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	explain "github.com/soroauth/soroauth-explain"
	"github.com/soroauth/soroauth-explain/internal/snapshot"
	soroauth "github.com/soroauth/soroauth-go"
	"github.com/stellar/go-stellar-sdk/keypair"
	"github.com/stellar/go-stellar-sdk/network"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// reviewLedger is the expiration used where an entry carries none of its own.
const reviewLedger = 4242

// preimageFor builds the preimage and payload soroauth-go would hand a Signer
// for entry, using the entry's own expiration so the review and Explain read
// the same number.
func preimageFor(t *testing.T, entry xdr.SorobanAuthorizationEntry, passphrase string) (xdr.HashIdPreimage, [32]byte, error) {
	t.Helper()
	valid := uint32(reviewLedger)
	if info, err := soroauth.Inspect(entry); err == nil && info.ValidUntilLedger != 0 {
		valid = info.ValidUntilLedger
	}
	pre, err := soroauth.Preimage(entry, valid, passphrase)
	if err != nil {
		return xdr.HashIdPreimage{}, [32]byte{}, err
	}
	payload, err := soroauth.Payload(pre)
	if err != nil {
		t.Fatal(err)
	}
	return pre, payload, nil
}

func entryOptions(t *testing.T, e snapshot.Entry) []explain.Option {
	t.Helper()
	assets, err := snapshot.ParseAssets(e.Assets)
	if err != nil {
		t.Fatal(err)
	}
	specs, err := snapshot.ParseSpecs(e.Specs)
	if err != nil {
		t.Fatal(err)
	}
	return []explain.Option{explain.WithNetwork(e.NetworkPassphrase), explain.WithAssets(assets...), explain.WithSpecs(specs)}
}

// TestReviewAgreesWithExplain is the check that ties the two libraries
// together. For every committed input whose credentials have a payload, the
// preimage soroauth-go builds for it is reviewed, and the review must say
// exactly what Explain says about the entry: the same actions, the same
// confidence, the same caveats, the same nonce and expiration. A wallet that
// shows Explain's output and a signer that checks ExplainPreimage's are
// therefore looking at the same account of the same bytes.
func TestReviewAgreesWithExplain(t *testing.T) {
	entries, err := snapshot.LoadEntries(entriesDir)
	if err != nil {
		t.Fatal(err)
	}
	compared := 0
	for _, e := range entries {
		if e.EntryXDR == "" {
			continue // a transaction envelope case, not an authorization entry
		}
		t.Run(e.Name, func(t *testing.T) {
			var entry xdr.SorobanAuthorizationEntry
			if err := xdr.SafeUnmarshalBase64(e.EntryXDR, &entry); err != nil {
				t.Fatal(err)
			}
			pre, payload, err := preimageFor(t, entry, e.NetworkPassphrase)
			if entry.Credentials.Type == xdr.SorobanCredentialsTypeSorobanCredentialsSourceAccount {
				if !errors.Is(err, soroauth.ErrSourceAccountCredentials) {
					t.Fatalf("source-account entry: Preimage err = %v, want ErrSourceAccountCredentials", err)
				}
				return // no payload to review: the envelope signature covers it
			}
			if err != nil {
				t.Fatal(err)
			}

			opts := entryOptions(t, e)
			exp, expErr := explain.Explain(entry, opts...)
			rev, revErr := explain.ExplainPreimage(pre, payload, opts...)
			if expErr != nil || revErr != nil {
				// A refusal must be the same refusal: an entry Explain will not
				// describe is not one a signer may be told is fine.
				for _, sentinel := range []error{explain.ErrDepthLimit, explain.ErrNodeLimit, explain.ErrEmptyArm} {
					if errors.Is(expErr, sentinel) != errors.Is(revErr, sentinel) {
						t.Fatalf("refusals differ on %v: Explain %v, ExplainPreimage %v", sentinel, expErr, revErr)
					}
				}
				if (expErr == nil) != (revErr == nil) {
					t.Fatalf("Explain err = %v, ExplainPreimage err = %v", expErr, revErr)
				}
				compared++
				return
			}

			if !reflect.DeepEqual(rev.Actions, exp.Actions) {
				t.Errorf("actions differ\nreview:  %+v\nexplain: %+v", rev.Actions, exp.Actions)
			}
			if rev.Confidence != exp.Confidence {
				t.Errorf("confidence: review %s, explain %s", rev.Confidence, exp.Confidence)
			}
			if !reflect.DeepEqual(rev.Unexplained, exp.Unexplained) {
				t.Errorf("unexplained differs\nreview:  %q\nexplain: %q", rev.Unexplained, exp.Unexplained)
			}
			if rev.Nonce != exp.Nonce {
				t.Errorf("nonce: review %d, explain %d", rev.Nonce, exp.Nonce)
			}
			if exp.ValidUntilLedger != 0 && rev.ValidUntilLedger != exp.ValidUntilLedger {
				t.Errorf("valid until: review %d, explain %d", rev.ValidUntilLedger, exp.ValidUntilLedger)
			}
			if rev.AddressBound != exp.AddressBound {
				t.Errorf("address bound: review %v, explain %v", rev.AddressBound, exp.AddressBound)
			}
			if rev.AddressBound && rev.Subject != exp.Subject {
				t.Errorf("subject: review %s, explain %s", rev.Subject, exp.Subject)
			}
			if !rev.AddressBound && rev.Subject != "" {
				t.Errorf("legacy payload names a subject %q it does not carry", rev.Subject)
			}
			if !rev.NetworkChecked {
				t.Error("network was given but not checked")
			}
			compared++
		})
	}
	// 35 inputs, 2 of them source-account. Fewer comparisons means inputs
	// were dropped without anyone noticing.
	if compared < 33 {
		t.Fatalf("compared %d entries, want at least 33", compared)
	}
}

func nativeTransfer(t *testing.T) xdr.SorobanAuthorizationEntry {
	t.Helper()
	var entry xdr.SorobanAuthorizationEntry
	if err := xdr.SafeUnmarshalBase64(entryXDR, &entry); err != nil {
		t.Fatal(err)
	}
	return entry
}

func TestExplainPreimageRefusesMismatchedPayload(t *testing.T) {
	pre, payload, err := preimageFor(t, nativeTransfer(t), network.TestNetworkPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	payload[0] ^= 1
	_, err = explain.ExplainPreimage(pre, payload, explain.WithNetwork(network.TestNetworkPassphrase))
	if !errors.Is(err, explain.ErrPayloadMismatch) {
		t.Fatalf("err = %v, want ErrPayloadMismatch", err)
	}
}

func TestExplainPreimageRefusesOtherNetwork(t *testing.T) {
	pre, payload, err := preimageFor(t, nativeTransfer(t), network.TestNetworkPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	_, err = explain.ExplainPreimage(pre, payload, explain.WithNetwork(network.PublicNetworkPassphrase))
	if !errors.Is(err, explain.ErrNetworkMismatch) {
		t.Fatalf("err = %v, want ErrNetworkMismatch", err)
	}
}

func TestExplainPreimageWithoutNetwork(t *testing.T) {
	pre, payload, err := preimageFor(t, nativeTransfer(t), network.TestNetworkPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	rev, err := explain.ExplainPreimage(pre, payload)
	if err != nil {
		t.Fatal(err)
	}
	if rev.NetworkChecked {
		t.Error("NetworkChecked is true with no network given")
	}
	// Without a passphrase no contract is labelled, so the transfer that is
	// decoded on testnet must not be decoded here.
	if rev.Confidence == explain.ConfidenceDecoded {
		t.Errorf("confidence = decoded with no network; the native contract cannot have been labelled")
	}
	if !hasNote(rev.Notes, "network this payload is bound to was not checked") {
		t.Errorf("notes %q do not say the network was not checked", rev.Notes)
	}
}

func TestExplainPreimageLegacyNamesNoSubject(t *testing.T) {
	pre, payload, err := preimageFor(t, nativeTransfer(t), network.TestNetworkPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	rev, err := explain.ExplainPreimage(pre, payload, explain.WithNetwork(network.TestNetworkPassphrase))
	if err != nil {
		t.Fatal(err)
	}
	if rev.PreimageType != explain.PreimageSorobanAuthorization || rev.AddressBound || rev.Subject != "" {
		t.Errorf("legacy review: type %q, bound %v, subject %q", rev.PreimageType, rev.AddressBound, rev.Subject)
	}
	if !hasNote(rev.Notes, "does not name the signing address") {
		t.Errorf("notes %q do not say the legacy payload names no address", rev.Notes)
	}
}

func TestExplainPreimageRefusesOtherPreimages(t *testing.T) {
	pre := xdr.HashIdPreimage{
		Type:        xdr.EnvelopeTypeEnvelopeTypeOpId,
		OperationId: &xdr.HashIdPreimageOperationId{SourceAccount: xdr.MustAddress(keypair.MustRandom().Address())},
	}
	payload, err := soroauth.Payload(pre)
	if err != nil {
		t.Fatal(err)
	}
	_, err = explain.ExplainPreimage(pre, payload)
	if !errors.Is(err, explain.ErrNotAuthorizationPreimage) {
		t.Fatalf("err = %v, want ErrNotAuthorizationPreimage", err)
	}
}

func TestExplainPreimageEmptyArm(t *testing.T) {
	pre := xdr.HashIdPreimage{Type: xdr.EnvelopeTypeEnvelopeTypeSorobanAuthorization}
	for _, typ := range []xdr.EnvelopeType{xdr.EnvelopeTypeEnvelopeTypeSorobanAuthorization, xdr.EnvelopeTypeEnvelopeTypeSorobanAuthorizationWithAddress} {
		pre.Type = typ
		if _, err := explain.ExplainPreimage(pre, [32]byte{}); !errors.Is(err, explain.ErrEmptyArm) {
			t.Errorf("%v: err = %v, want ErrEmptyArm", typ, err)
		}
	}
}

// TestExplainPreimageNilKeyInTree: an account address with a nil ed25519 key
// as a call argument makes the SDK's encoder panic. A preimage holding one is
// refused with ErrEmptyArm instead.
func TestExplainPreimageNilKeyInTree(t *testing.T) {
	pre, _, err := preimageFor(t, nativeTransfer(t), network.TestNetworkPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	noKey := xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeAccount, AccountId: &xdr.AccountId{Type: xdr.PublicKeyTypePublicKeyTypeEd25519}}
	pre.SorobanAuthorization.Invocation.Function.ContractFn.Args[1] = xdr.ScVal{Type: xdr.ScValTypeScvAddress, Address: &noKey}
	if _, err := explain.ExplainPreimage(pre, [32]byte{}); !errors.Is(err, explain.ErrEmptyArm) {
		t.Fatalf("err = %v, want ErrEmptyArm", err)
	}
	pre.Type = xdr.EnvelopeTypeEnvelopeTypeSorobanAuthorizationWithAddress
	pre.SorobanAuthorizationWithAddress = &xdr.HashIdPreimageSorobanAuthorizationWithAddress{Address: noKey}
	if _, err := explain.ExplainPreimage(pre, [32]byte{}); !errors.Is(err, explain.ErrEmptyArm) {
		t.Fatalf("nil-key subject: err = %v, want ErrEmptyArm", err)
	}
}

func TestExplainPreimageRejectsBadLimits(t *testing.T) {
	pre, payload, err := preimageFor(t, nativeTransfer(t), network.TestNetworkPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := explain.ExplainPreimage(pre, payload, explain.WithMaxDepth(0)); err == nil {
		t.Error("max depth 0 accepted")
	}
	if _, err := explain.ExplainPreimage(pre, payload, explain.WithMaxNodes(0)); err == nil {
		t.Error("max nodes 0 accepted")
	}
}

func TestExplainPreimageDoesNotModifyInput(t *testing.T) {
	pre, payload, err := preimageFor(t, nativeTransfer(t), network.TestNetworkPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	before, err := xdr.MarshalBase64(pre)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := explain.ExplainPreimage(pre, payload, explain.WithNetwork(network.TestNetworkPassphrase)); err != nil {
		t.Fatal(err)
	}
	after, err := xdr.MarshalBase64(pre)
	if err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Error("ExplainPreimage changed its input")
	}
}

// reviewingSigner is the pattern the README shows: a soroauth-go Signer that
// reviews what it is handed and only lets inner sign a decoded review. It
// lives in a test because this library has no Signer of its own.
func reviewingSigner(inner soroauth.Signer, passphrase string, seen *[]explain.Review) soroauth.Signer {
	return soroauth.SignerFunc(inner.Address(), func(ctx context.Context, pre xdr.HashIdPreimage, payload [32]byte) (xdr.ScVal, error) {
		rev, err := explain.ExplainPreimage(pre, payload, explain.WithNetwork(passphrase))
		if err != nil {
			return xdr.ScVal{}, err
		}
		*seen = append(*seen, rev)
		if rev.Confidence != explain.ConfidenceDecoded {
			return xdr.ScVal{}, errNotDecoded
		}
		return inner.Sign(ctx, pre, payload)
	})
}

var errNotDecoded = errors.New("review is not decoded; refusing to sign")

// TestReviewGatesSoroauthGoSigning runs the full loop through soroauth-go:
// AuthorizeEntry builds the preimage and hands it to the signer, the signer
// reviews it, and only a decoded review reaches the key. The keypair is
// generated in the test and never leaves it.
func TestReviewGatesSoroauthGoSigning(t *testing.T) {
	entries, err := snapshot.LoadEntries(entriesDir)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]snapshot.Entry{}
	for _, e := range entries {
		byName[e.Name] = e
	}

	for _, tc := range []struct {
		name     string
		wantSign bool
	}{
		{"built_native_sac_transfer", true},
		{"built_impostor_transfer", false},
		{"built_unknown_function", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, ok := byName[tc.name]
			if !ok {
				t.Fatalf("no input %s", tc.name)
			}
			var entry xdr.SorobanAuthorizationEntry
			if err := xdr.SafeUnmarshalBase64(e.EntryXDR, &entry); err != nil {
				t.Fatal(err)
			}
			kp := keypair.MustRandom()
			// Point the entry's credentials at the test key, so AuthorizeEntry
			// has a node to sign.
			addr, err := soroauth.ParseAddress(kp.Address())
			if err != nil {
				t.Fatal(err)
			}
			entry.Credentials.Address.Address = addr

			var seen []explain.Review
			signer := reviewingSigner(soroauth.NewEd25519Signer(kp), e.NetworkPassphrase, &seen)
			signed, err := soroauth.AuthorizeEntry(context.Background(), entry, signer, reviewLedger, e.NetworkPassphrase)
			if len(seen) != 1 {
				t.Fatalf("signer reviewed %d payloads, want 1", len(seen))
			}
			exp, xerr := explain.Explain(entry, explain.WithNetwork(e.NetworkPassphrase))
			if xerr != nil {
				t.Fatal(xerr)
			}
			if !reflect.DeepEqual(seen[0].Actions, exp.Actions) {
				t.Errorf("the signer reviewed different actions from the ones Explain shows")
			}
			if tc.wantSign {
				if err != nil {
					t.Fatalf("decoded entry was not signed: %v", err)
				}
				info, err := soroauth.Inspect(signed)
				if err != nil {
					t.Fatal(err)
				}
				if !info.TopLevelSigned {
					t.Error("decoded entry came back unsigned")
				}
				return
			}
			if !errors.Is(err, errNotDecoded) {
				t.Fatalf("AuthorizeEntry err = %v, want the review's refusal", err)
			}
		})
	}
}

func hasNote(notes []string, part string) bool {
	for _, n := range notes {
		if strings.Contains(n, part) {
			return true
		}
	}
	return false
}

// TestExplainPreimageExpirationZeroNote: a signing payload with expiration 0
// carries the same note an entry does, and one with any other expiration
// does not.
func TestExplainPreimageExpirationZeroNote(t *testing.T) {
	for _, tc := range []struct {
		name     string
		valid    uint32
		wantNote bool
	}{
		{"expiration 0", 0, true},
		{"expiration 1", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// soroauth.Preimage refuses expiration 0, so set it on the
			// built preimage. The payload is recomputed over the result.
			pre, _, err := preimageFor(t, nativeTransfer(t), network.TestNetworkPassphrase)
			if err != nil {
				t.Fatal(err)
			}
			pre.SorobanAuthorization.SignatureExpirationLedger = xdr.Uint32(tc.valid)
			payload, err := soroauth.Payload(pre)
			if err != nil {
				t.Fatal(err)
			}
			rev, err := explain.ExplainPreimage(pre, payload, explain.WithNetwork(network.TestNetworkPassphrase))
			if err != nil {
				t.Fatal(err)
			}
			if got := hasNote(rev.Notes, explain.ExpirationZeroNote); got != tc.wantNote {
				t.Errorf("notes = %q, want the expiration note: %v", rev.Notes, tc.wantNote)
			}
		})
	}
}
