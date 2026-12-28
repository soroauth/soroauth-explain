package explain

import (
	"strings"
	"testing"

	"github.com/stellar/go-stellar-sdk/strkey"
	"github.com/stellar/go-stellar-sdk/xdr"
)

var issuerKey = [32]byte{0x09, 0x09, 0x09, 0x09}

func issuedAsset(t testing.TB, code string) xdr.Asset {
	t.Helper()
	issuer, err := strkey.Encode(strkey.VersionByteAccountID, issuerKey[:])
	if err != nil {
		t.Fatal(err)
	}
	a, err := xdr.NewCreditAsset(code, issuer)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func muxedAccountAddress(key [32]byte, id uint64) xdr.ScAddress {
	return xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeMuxedAccount,
		MuxedAccount: &xdr.MuxedEd25519Account{Id: xdr.Uint64(id), Ed25519: xdr.Uint256(key)}}
}

// TestIssuerEffect: on a derived issued-asset SAC, a decoded transfer or
// transfer_from whose sender or recipient is the asset's issuer says it is a
// mint or a burn, in the host's order (rs-soroban-env event.rs:47-65 at
// f5a9fb79): sender equal to recipient first, then sender, then recipient.
// Kind and confidence never change, and nothing is said where the issuer is
// not known from a derivation.
func TestIssuerEffect(t *testing.T) {
	short := issuedAsset(t, "ISS")
	long := issuedAsset(t, "ISSUEDTWELVE")
	shortSAC := sacAddress(t, short, testnetPassphrase)
	longSAC := sacAddress(t, long, testnetPassphrase)
	nativeSAC := sacAddress(t, xdr.MustNewNativeAsset(), testnetPassphrase)

	issuer := addrVal(accountAddress(issuerKey))
	holder := addrVal(accountAddress(testAccountKey))
	spender := addrVal(accountAddress(otherKey))
	amount := i128Val(10000000)
	withAssets := []Option{WithNetwork(testnetPassphrase), WithAssets(short, long)}

	tests := []struct {
		name       string
		contract   xdr.ScAddress
		fn         string
		args       []xdr.ScVal
		opts       []Option
		wantEffect string
		wantKind   ActionKind
		wantConf   Confidence
		wantClause string
	}{
		{"issuer_sends_mints", shortSAC, "transfer", []xdr.ScVal{issuer, holder, amount}, withAssets,
			"mint", "token_transfer", ConfidenceDecoded, "; the sender is the asset's issuer, so under CAP-67 it is a mint"},
		{"issuer_receives_burns", shortSAC, "transfer", []xdr.ScVal{holder, issuer, amount}, withAssets,
			"burn", "token_transfer", ConfidenceDecoded, "; the recipient is the asset's issuer, so under CAP-67 it is a burn"},
		{"issuer_to_itself_is_a_transfer", shortSAC, "transfer", []xdr.ScVal{issuer, issuer, amount}, withAssets,
			"", "token_transfer", ConfidenceDecoded, ""},
		{"neither_is_the_issuer", shortSAC, "transfer", []xdr.ScVal{holder, spender, amount}, withAssets,
			"", "token_transfer", ConfidenceDecoded, ""},
		{"alphanum12_issuer_sends_mints", longSAC, "transfer", []xdr.ScVal{issuer, holder, amount}, withAssets,
			"mint", "token_transfer", ConfidenceDecoded, "under CAP-67 it is a mint"},
		{"transfer_from_issuer_mints", longSAC, "transfer_from", []xdr.ScVal{spender, issuer, holder, amount}, withAssets,
			"mint", "token_transfer_from", ConfidenceDecoded, "under CAP-67 it is a mint"},
		{"transfer_from_to_issuer_burns", longSAC, "transfer_from", []xdr.ScVal{spender, holder, issuer, amount}, withAssets,
			"burn", "token_transfer_from", ConfidenceDecoded, "under CAP-67 it is a burn"},
		// The spender is not a party to the transfer; the host compares from
		// and to only.
		{"transfer_from_issuer_as_spender", longSAC, "transfer_from", []xdr.ScVal{issuer, holder, spender, amount}, withAssets,
			"", "token_transfer_from", ConfidenceDecoded, ""},
		{"contract_recipient", shortSAC, "transfer", []xdr.ScVal{issuer, addrVal(contractAddress(testContractKey)), amount}, withAssets,
			"mint", "token_transfer", ConfidenceDecoded, "under CAP-67 it is a mint"},
		// A muxed recipient is not rendered, so the action is opaque and no
		// role is named for an address the reader cannot see.
		{"muxed_issuer_recipient_says_nothing", shortSAC, "transfer", []xdr.ScVal{holder, addrVal(muxedAccountAddress(issuerKey, 5)), amount}, withAssets,
			"", "token_transfer", ConfidenceOpaque, ""},
		// Without the asset as a candidate, the issuer is not known.
		{"asset_not_a_candidate", shortSAC, "transfer", []xdr.ScVal{issuer, holder, amount}, []Option{WithNetwork(testnetPassphrase)},
			"", "token_transfer", ConfidencePartial, ""},
		{"no_network", shortSAC, "transfer", []xdr.ScVal{issuer, holder, amount}, []Option{WithAssets(short)},
			"", "token_transfer", ConfidencePartial, ""},
		// A contract that is not the asset's SAC never earns the issuer.
		{"impostor_contract", contractAddress(testContractKey), "transfer", []xdr.ScVal{issuer, holder, amount}, withAssets,
			"", "token_transfer", ConfidencePartial, ""},
		// The native asset has no issuer.
		{"native", nativeSAC, "transfer", []xdr.ScVal{issuer, holder, amount}, withAssets,
			"", "token_transfer", ConfidenceDecoded, ""},
		// burn and approve are not transfers.
		{"approve_is_not_a_transfer", shortSAC, "approve", []xdr.ScVal{issuer, holder, amount, {Type: xdr.ScValTypeScvU32, U32: new(xdr.Uint32)}}, withAssets,
			"", "token_approve", ConfidenceDecoded, ""},
		{"burn_by_issuer", shortSAC, "burn", []xdr.ScVal{issuer, amount}, withAssets,
			"", "token_burn", ConfidenceDecoded, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exp := explainChecked(t, addressEntry(callInvocation(tt.contract, tt.fn, tt.args)), tt.opts...)
			a := exp.Actions[0]
			if a.Kind != tt.wantKind || a.Confidence != tt.wantConf || exp.Confidence != tt.wantConf {
				t.Fatalf("kind %s, confidence %s; want %s, %s", a.Kind, a.Confidence, tt.wantKind, tt.wantConf)
			}
			f, ok := fieldByName(a, "issuer_effect")
			if ok != (tt.wantEffect != "") || f.Value != tt.wantEffect {
				t.Fatalf("issuer_effect = %+v (present %v), want %q", f, ok, tt.wantEffect)
			}
			if ok && (f.Confidence != ConfidenceDecoded || f.Raw != "") {
				t.Fatalf("issuer_effect = %+v", f)
			}
			if tt.wantClause == "" {
				if strings.Contains(a.Summary, "CAP-67") || strings.Contains(a.Summary, "issuer") {
					t.Fatalf("summary = %q, want no issuer clause", a.Summary)
				}
				return
			}
			if !strings.HasPrefix(a.Summary, "Transfer ") || !strings.HasSuffix(a.Summary, tt.wantClause) {
				t.Fatalf("summary = %q, want it to end %q", a.Summary, tt.wantClause)
			}
			if len(exp.Unexplained) != 0 {
				t.Fatalf("a decoded mint or burn has notes %q", exp.Unexplained)
			}
		})
	}
}

// TestIssuerEffectMalformed: an argument arm issuerEffect cannot read yields
// no clause rather than a guess.
func TestIssuerEffectMalformed(t *testing.T) {
	sig, ok := registry.Lookup("transfer", []xdr.ScVal{addrVal(accountAddress(issuerKey)), addrVal(accountAddress(testAccountKey)), i128Val(1)})
	if !ok {
		t.Fatal("transfer not registered")
	}
	asset := issuedAsset(t, "ISS")
	issuer := addrVal(accountAddress(issuerKey))
	amount := i128Val(1)
	for name, args := range map[string][]xdr.ScVal{
		"muxed_sender":       {addrVal(muxedAccountAddress(issuerKey, 1)), addrVal(accountAddress(testAccountKey)), amount},
		"nil_sender_key":     {addrVal(xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeAccount}), issuer, amount},
		"nil_contract":       {issuer, addrVal(xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract}), amount},
		"liquidity_pool":     {issuer, addrVal(xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeLiquidityPool}), amount},
		"non_address_sender": {i128Val(1), issuer, amount},
		"too_few_arguments":  {issuer},
	} {
		t.Run(name, func(t *testing.T) {
			if effect, clause := issuerEffect(sig, asset, args); effect != "" || clause != "" {
				t.Fatalf("got %q, %q", effect, clause)
			}
		})
	}
	if effect, _ := issuerEffect(sig, xdr.MustNewNativeAsset(), []xdr.ScVal{issuer, addrVal(accountAddress(testAccountKey)), amount}); effect != "" {
		t.Fatalf("native asset: got %q", effect)
	}
	if effect, _ := issuerEffect(sig, xdr.Asset{Type: xdr.AssetTypeAssetTypeCreditAlphanum4}, []xdr.ScVal{issuer, addrVal(accountAddress(testAccountKey)), amount}); effect != "" {
		t.Fatalf("malformed asset: got %q", effect)
	}
}
