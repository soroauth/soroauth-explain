package explain

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/soroauth/soroauth-explain/interfaces"
	"github.com/soroauth/soroauth-explain/spec"
	soroauth "github.com/soroauth/soroauth-go"
	"github.com/stellar/go-stellar-sdk/xdr"
)

var (
	delegateKeyA = [32]byte{0xa0}
	delegateKeyB = [32]byte{0xb0}
	otherKey     = [32]byte{0x03}
)

func i128Val(n int64) xdr.ScVal {
	return xdr.ScVal{Type: xdr.ScValTypeScvI128, I128: &xdr.Int128Parts{Hi: 0, Lo: xdr.Uint64(n)}}
}

func addrVal(a xdr.ScAddress) xdr.ScVal {
	return xdr.ScVal{Type: xdr.ScValTypeScvAddress, Address: &a}
}

func callInvocation(contract xdr.ScAddress, fn string, args []xdr.ScVal, subs ...xdr.SorobanAuthorizedInvocation) xdr.SorobanAuthorizedInvocation {
	return xdr.SorobanAuthorizedInvocation{
		Function: xdr.SorobanAuthorizedFunction{
			Type: xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeContractFn,
			ContractFn: &xdr.InvokeContractArgs{
				ContractAddress: contract,
				FunctionName:    xdr.ScSymbol(fn),
				Args:            args,
			},
		},
		SubInvocations: subs,
	}
}

func createInvocation(deployer xdr.ScAddress, args []xdr.ScVal) xdr.SorobanAuthorizedInvocation {
	pre := xdr.ContractIdPreimage{
		Type:        xdr.ContractIdPreimageTypeContractIdPreimageFromAddress,
		FromAddress: &xdr.ContractIdPreimageFromAddress{Address: deployer, Salt: xdr.Uint256{0x5a}},
	}
	exe := xdr.ContractExecutable{Type: xdr.ContractExecutableTypeContractExecutableWasm, WasmHash: &xdr.Hash{0x77}}
	if args == nil {
		return xdr.SorobanAuthorizedInvocation{Function: xdr.SorobanAuthorizedFunction{
			Type:                 xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeCreateContractHostFn,
			CreateContractHostFn: &xdr.CreateContractArgs{ContractIdPreimage: pre, Executable: exe},
		}}
	}
	return xdr.SorobanAuthorizedInvocation{Function: xdr.SorobanAuthorizedFunction{
		Type:                   xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeCreateContractV2HostFn,
		CreateContractV2HostFn: &xdr.CreateContractArgsV2{ContractIdPreimage: pre, Executable: exe, ConstructorArgs: args},
	}}
}

func deploySACInvocation(asset xdr.Asset) xdr.SorobanAuthorizedInvocation {
	return xdr.SorobanAuthorizedInvocation{Function: xdr.SorobanAuthorizedFunction{
		Type: xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeCreateContractHostFn,
		CreateContractHostFn: &xdr.CreateContractArgs{
			ContractIdPreimage: xdr.ContractIdPreimage{Type: xdr.ContractIdPreimageTypeContractIdPreimageFromAsset, FromAsset: &asset},
			Executable:         xdr.ContractExecutable{Type: xdr.ContractExecutableTypeContractExecutableStellarAsset},
		},
	}}
}

func addressEntry(root xdr.SorobanAuthorizedInvocation) xdr.SorobanAuthorizationEntry {
	return xdr.SorobanAuthorizationEntry{
		Credentials: xdr.SorobanCredentials{
			Type: xdr.SorobanCredentialsTypeSorobanCredentialsAddress,
			Address: &xdr.SorobanAddressCredentials{
				Address:                   accountAddress(testAccountKey),
				Nonce:                     42,
				SignatureExpirationLedger: 1234567,
				Signature:                 xdr.ScVal{Type: xdr.ScValTypeScvVoid},
			},
		},
		RootInvocation: root,
	}
}

func signedVal() xdr.ScVal {
	return vecVal(u32Val(1))
}

func delegatesEntry(root xdr.SorobanAuthorizedInvocation) xdr.SorobanAuthorizationEntry {
	return xdr.SorobanAuthorizationEntry{
		Credentials: xdr.SorobanCredentials{
			Type: xdr.SorobanCredentialsTypeSorobanCredentialsAddressWithDelegates,
			AddressWithDelegates: &xdr.SorobanAddressCredentialsWithDelegates{
				AddressCredentials: xdr.SorobanAddressCredentials{
					Address:                   contractAddress(testContractKey),
					Nonce:                     -1,
					SignatureExpirationLedger: 99,
					Signature:                 xdr.ScVal{Type: xdr.ScValTypeScvVoid},
				},
				Delegates: []xdr.SorobanDelegateSignature{
					{Address: accountAddress(delegateKeyA), Signature: signedVal(), NestedDelegates: []xdr.SorobanDelegateSignature{
						{Address: accountAddress(delegateKeyB), Signature: xdr.ScVal{Type: xdr.ScValTypeScvVoid}},
					}},
					{Address: accountAddress(delegateKeyB), Signature: signedVal()},
				},
			},
		},
		RootInvocation: root,
	}
}

func sourceAccountEntry(root xdr.SorobanAuthorizedInvocation) xdr.SorobanAuthorizationEntry {
	return xdr.SorobanAuthorizationEntry{
		Credentials:    xdr.SorobanCredentials{Type: xdr.SorobanCredentialsTypeSorobanCredentialsSourceAccount},
		RootInvocation: root,
	}
}

// checkInvariants asserts the rules every Explanation obeys, at every level:
// confidence is the floor of its actions and delegates, anything not decoded
// says why, and no Summary disagrees with its Fields.
func checkInvariants(t testing.TB, exp Explanation) {
	t.Helper()
	if exp.Confidence != ConfidenceDecoded && len(exp.Unexplained) == 0 {
		t.Errorf("%s explanation of %q has an empty Unexplained", exp.Confidence, exp.Subject)
	}
	want := ConfidenceDecoded
	for _, a := range exp.Actions {
		want = Floor(want, a.Confidence)
		checkAction(t, a)
	}
	for _, d := range exp.Delegates {
		want = Floor(want, d.Confidence)
		checkInvariants(t, d)
	}
	if exp.Confidence != want {
		t.Errorf("confidence of %q = %s, floor of its nodes is %s", exp.Subject, exp.Confidence, want)
	}
}

func checkAction(t testing.TB, a Action) {
	t.Helper()
	checkSummaryAgrees(t, a)
	floor := a.Confidence
	for _, f := range a.Fields {
		if Floor(floor, f.Confidence) != floor {
			t.Errorf("action %q is %s but field %s is %s", a.Summary, a.Confidence, f.Name, f.Confidence)
		}
	}
	for _, s := range a.Sub {
		if Floor(a.Confidence, s.Confidence) != a.Confidence {
			t.Errorf("action %q is %s but a sub-action is %s", a.Summary, a.Confidence, s.Confidence)
		}
		checkAction(t, s)
	}
}

func explainChecked(t testing.TB, entry xdr.SorobanAuthorizationEntry, opts ...Option) Explanation {
	t.Helper()
	before, err := entry.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	exp, err := Explain(entry, opts...)
	if err != nil {
		t.Fatalf("Explain: %v", err)
	}
	after, err := entry.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("Explain modified the caller's entry")
	}
	checkInvariants(t, exp)
	return exp
}

// TestExplainSourceAccount: the arm changes who authorizes, not what. The
// invocation tree is explained and floors the confidence like any other
// entry's; an opaque call makes a source-account entry opaque.
func TestExplainSourceAccount(t *testing.T) {
	opaque := explainChecked(t, sourceAccountEntry(callInvocation(contractAddress(testContractKey), "do_thing", nil)))
	if opaque.CredentialType != soroauth.CredentialTypeSourceAccount || opaque.Subject != "" || opaque.Signed || opaque.Nonce != 0 {
		t.Fatalf("structure = %+v", opaque)
	}
	if len(opaque.Actions) != 1 || opaque.Actions[0].Function != "do_thing" {
		t.Fatalf("the authorized call is not shown: %+v", opaque.Actions)
	}
	if opaque.Confidence != ConfidenceOpaque || len(opaque.Unexplained) == 0 {
		t.Fatalf("confidence = %s, unexplained = %q; want opaque with reasons", opaque.Confidence, opaque.Unexplained)
	}

	decoded := explainChecked(t, sourceAccountEntry(createInvocation(accountAddress(testAccountKey), nil)))
	if decoded.Confidence != ConfidenceDecoded || len(decoded.Actions) != 1 || decoded.Actions[0].Kind != ActionCreateContract {
		t.Fatalf("got %+v", decoded)
	}
}

func TestExplainOpaqueCall(t *testing.T) {
	contract := contractAddress(testContractKey)
	entry := addressEntry(callInvocation(contract, "do_thing",
		[]xdr.ScVal{addrVal(accountAddress(otherKey)), i128Val(1000000000), symVal("x")}))
	exp := explainChecked(t, entry)

	if exp.Confidence != ConfidenceOpaque {
		t.Fatalf("confidence = %s, want opaque", exp.Confidence)
	}
	if exp.Nonce != 42 || exp.ValidUntilLedger != 1234567 || exp.Signed || exp.CredentialType != "address" {
		t.Fatalf("structure = %+v", exp)
	}
	a := exp.Actions[0]
	if a.Kind != ActionInvokeContract || a.Function != "do_thing" || a.Contract != exp.Actions[0].Fields[0].Value {
		t.Fatalf("action = %+v", a)
	}
	if !strings.Contains(a.Summary, "Call do_thing on C") || !strings.HasSuffix(a.Summary, "with 3 arguments") {
		t.Fatalf("summary = %q", a.Summary)
	}
	if got := a.Fields[4].Value; got != "i128(1000000000)" {
		t.Fatalf("arg[1] = %q, want the raw integer", got)
	}
}

func TestExplainUnplainFunctionName(t *testing.T) {
	exp := explainChecked(t, addressEntry(callInvocation(contractAddress(testContractKey), "a\x1bb", nil)))
	if a := exp.Actions[0]; a.Function != `"a\x1bb"` || strings.Contains(a.Summary, "\x1b") {
		t.Fatalf("function name not quoted: %+v", a)
	}
}

func TestExplainCreateContract(t *testing.T) {
	deployer := accountAddress(testAccountKey)
	tests := []struct {
		name string
		root xdr.SorobanAuthorizedInvocation
		want Confidence
	}{
		{"v1", createInvocation(deployer, nil), ConfidenceDecoded},
		{"v2_no_constructor_args", createInvocation(deployer, []xdr.ScVal{}), ConfidenceDecoded},
		{"v2_constructor_args", createInvocation(deployer, []xdr.ScVal{u32Val(1)}), ConfidencePartial},
		{"v2_opaque_constructor_arg", createInvocation(deployer, []xdr.ScVal{symVal("no good")}), ConfidenceOpaque},
		{"deploy_native_sac", deploySACInvocation(xdr.MustNewNativeAsset()), ConfidenceDecoded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exp := explainChecked(t, addressEntry(tt.root))
			if exp.Confidence != tt.want {
				t.Fatalf("confidence = %s, want %s; %+v", exp.Confidence, tt.want, exp)
			}
			if exp.Actions[0].Kind != ActionCreateContract {
				t.Fatalf("kind = %s", exp.Actions[0].Kind)
			}
			if tt.want == ConfidenceDecoded && len(exp.Unexplained) != 0 {
				t.Fatalf("decoded with notes %q", exp.Unexplained)
			}
			t.Log(exp.Actions[0].Summary)
		})
	}
}

// TestExplainFloorAcrossTree puts a decoded root over an opaque sub-invocation
// three levels down. The opaque node must pull every level above it down.
func TestExplainFloorAcrossTree(t *testing.T) {
	deep := callInvocation(contractAddress(testContractKey), "hidden", nil)
	mid := createInvocation(accountAddress(testAccountKey), nil)
	mid.SubInvocations = []xdr.SorobanAuthorizedInvocation{deep}
	root := createInvocation(accountAddress(testAccountKey), nil)
	root.SubInvocations = []xdr.SorobanAuthorizedInvocation{mid}

	exp := explainChecked(t, addressEntry(root))
	if exp.Confidence != ConfidenceOpaque || exp.Actions[0].Confidence != ConfidenceOpaque || exp.Actions[0].Sub[0].Confidence != ConfidenceOpaque {
		t.Fatalf("an opaque leaf did not floor its ancestors: %+v", exp)
	}
	if len(exp.Unexplained) != 1 || !strings.Contains(exp.Unexplained[0], "hidden") {
		t.Fatalf("unexplained = %q", exp.Unexplained)
	}
}

func TestExplainDelegates(t *testing.T) {
	for _, tt := range []struct {
		name string
		root xdr.SorobanAuthorizedInvocation
		want Confidence
	}{
		{"decoded_payload", createInvocation(accountAddress(testAccountKey), nil), ConfidenceDecoded},
		{"opaque_payload", callInvocation(contractAddress(testContractKey), "do_thing", nil), ConfidenceOpaque},
	} {
		t.Run(tt.name, func(t *testing.T) {
			exp := explainChecked(t, delegatesEntry(tt.root))
			if len(exp.Delegates) != 2 || len(exp.Delegates[0].Delegates) != 1 {
				t.Fatalf("delegate tree = %+v", exp.Delegates)
			}
			// Every delegate at every depth carries the payload's confidence:
			// shown alone, a delegate must not look more certain than what it
			// signs.
			var walk func([]Explanation)
			walk = func(ds []Explanation) {
				for _, d := range ds {
					if d.Confidence != tt.want || d.CredentialType != CredentialTypeDelegate || len(d.Actions) != 1 {
						t.Errorf("delegate %s: %+v", d.Subject, d)
					}
					walk(d.Delegates)
				}
			}
			walk(exp.Delegates)
			if !exp.Delegates[0].Signed || exp.Delegates[0].Delegates[0].Signed || !exp.Delegates[1].Signed {
				t.Fatalf("signed flags wrong: %+v", exp.Delegates)
			}
			if exp.Confidence != tt.want {
				t.Fatalf("confidence = %s, want %s", exp.Confidence, tt.want)
			}
		})
	}
}

// TestExplainFloorsAcrossDelegates checks the aggregation itself: a delegate
// less certain than the entry's own actions pulls the top level down.
func TestExplainFloorsAcrossDelegates(t *testing.T) {
	w := newWalker(DefaultMaxDepth, DefaultMaxNodes)
	nodes := []soroauth.NodeInfo{{Address: "GA", Nested: []soroauth.NodeInfo{{Address: "GB"}}}}
	ds, err := w.explainDelegates(nodes, []Action{}, ConfidencePartial, []string{"why"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if ds[0].Confidence != ConfidencePartial || ds[0].Delegates[0].Confidence != ConfidencePartial {
		t.Fatalf("delegates = %+v", ds)
	}
}

func fieldByName(a Action, name string) (Field, bool) {
	for _, f := range a.Fields {
		if f.Name == name {
			return f, true
		}
	}
	return Field{}, false
}

func sacAddress(t testing.TB, a xdr.Asset, passphrase string) xdr.ScAddress {
	t.Helper()
	addr, err := soroauth.ParseAddress(mustSAC(t, a, passphrase))
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

func transferArgs() []xdr.ScVal {
	return []xdr.ScVal{addrVal(accountAddress(testAccountKey)), addrVal(accountAddress(otherKey)), i128Val(1000000000)}
}

// TestExplainTokenTransfer: a SEP-41 transfer is decoded only on the native
// SAC derived on the caller's network. Everywhere else the call shape is
// known but the asset and decimals are not: partial, with the raw amount.
func TestExplainTokenTransfer(t *testing.T) {
	nativeSAC := sacAddress(t, xdr.MustNewNativeAsset(), testnetPassphrase)
	entry := addressEntry(callInvocation(nativeSAC, "transfer", transferArgs()))

	exp := explainChecked(t, entry, WithNetwork(testnetPassphrase))
	a := exp.Actions[0]
	if exp.Confidence != ConfidenceDecoded || a.Kind != "token_transfer" || len(exp.Unexplained) != 0 {
		t.Fatalf("got %+v", exp)
	}
	if !strings.HasPrefix(a.Summary, "Transfer 100.0000000 native from G") {
		t.Fatalf("summary = %q", a.Summary)
	}
	amount, _ := fieldByName(a, "amount")
	if amount.Value != "100.0000000" || amount.Raw != "1000000000" || amount.Confidence != ConfidenceDecoded {
		t.Fatalf("amount = %+v; Raw must carry the integer from the bytes", amount)
	}

	fakeXLM := xdr.MustNewCreditAsset("XLM", usdcIssuerGAHK)
	for name, tc := range map[string]struct {
		entry xdr.SorobanAuthorizationEntry
		opts  []Option
		note  string
	}{
		"no_network":    {entry, nil, "No network passphrase was given"},
		"other_network": {entry, []Option{WithNetwork(publicPassphrase)}, "is not identified on this network"},
		"impostor":      {addressEntry(callInvocation(sacAddress(t, fakeXLM, testnetPassphrase), "transfer", transferArgs())), []Option{WithNetwork(testnetPassphrase)}, "is not identified on this network"},
		"arbitrary":     {addressEntry(callInvocation(contractAddress(testContractKey), "transfer", transferArgs())), []Option{WithNetwork(testnetPassphrase)}, "is not identified on this network"},
	} {
		t.Run(name, func(t *testing.T) {
			exp := explainChecked(t, tc.entry, tc.opts...)
			a := exp.Actions[0]
			if exp.Confidence != ConfidencePartial || a.Confidence != ConfidencePartial {
				t.Fatalf("confidence = %s, want partial", exp.Confidence)
			}
			if _, ok := fieldByName(a, "asset"); ok {
				t.Fatal("labelled without a derivation on this network")
			}
			amount, _ := fieldByName(a, "amount")
			if amount.Value != "1000000000" || amount.Raw != "" || amount.Confidence != ConfidencePartial {
				t.Fatalf("amount = %+v; want the raw integer, unscaled", amount)
			}
			if !strings.Contains(a.Summary, "units of the token at C") {
				t.Fatalf("summary = %q", a.Summary)
			}
			joined := strings.Join(exp.Unexplained, "\n")
			if !strings.Contains(joined, tc.note) || !strings.Contains(joined, "a matching signature does not show") {
				t.Fatalf("unexplained = %q", exp.Unexplained)
			}
		})
	}
}

func TestExplainTokenFunctions(t *testing.T) {
	sac := sacAddress(t, xdr.MustNewNativeAsset(), testnetPassphrase)
	a, b, c := addrVal(accountAddress(testAccountKey)), addrVal(accountAddress(otherKey)), addrVal(contractAddress(testContractKey))
	tests := []struct {
		fn   string
		args []xdr.ScVal
		want string
	}{
		{"approve", []xdr.ScVal{a, b, i128Val(5), u32Val(900)}, "Allow " + b.Address.AccountId.Address() + " to spend up to 0.0000005 native from " + a.Address.AccountId.Address() + " until ledger 900, replacing any current allowance"},
		{"transfer_from", []xdr.ScVal{c, a, b, i128Val(10000000)}, "Transfer 1.0000000 native from " + a.Address.AccountId.Address() + " to " + b.Address.AccountId.Address() + ", spending the allowance of CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ"},
		{"burn", []xdr.ScVal{a, i128Val(0)}, "Burn 0.0000000 native from " + a.Address.AccountId.Address()},
		{"burn_from", []xdr.ScVal{c, a, i128Val(1)}, "Burn 0.0000001 native from " + a.Address.AccountId.Address() + ", spending the allowance of CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ"},
	}
	for _, tt := range tests {
		t.Run(tt.fn, func(t *testing.T) {
			exp := explainChecked(t, addressEntry(callInvocation(sac, tt.fn, tt.args)), WithNetwork(testnetPassphrase))
			if exp.Confidence != ConfidenceDecoded || exp.Actions[0].Summary != tt.want {
				t.Fatalf("got %s %q\nwant %q", exp.Confidence, exp.Actions[0].Summary, tt.want)
			}
		})
	}
}

// TestExplainTokenNotMatched: a name alone never earns an interpretation,
// even on the real native SAC.
func TestExplainTokenNotMatched(t *testing.T) {
	sac := sacAddress(t, xdr.MustNewNativeAsset(), testnetPassphrase)
	for name, args := range map[string][]xdr.ScVal{
		"wrong_arity":       append(transferArgs(), u32Val(1)),
		"amount_not_i128":   {transferArgs()[0], transferArgs()[1], u32Val(1)},
		"address_not_value": {symVal("x"), transferArgs()[1], i128Val(1)},
	} {
		t.Run(name, func(t *testing.T) {
			exp := explainChecked(t, addressEntry(callInvocation(sac, "transfer", args)), WithNetwork(testnetPassphrase))
			a := exp.Actions[0]
			if a.Kind != ActionInvokeContract || exp.Confidence != ConfidenceOpaque {
				t.Fatalf("got %s %s", a.Kind, exp.Confidence)
			}
			if !strings.Contains(a.Summary, "the Stellar Asset Contract for native") {
				t.Fatalf("the contract's derived label should still show: %q", a.Summary)
			}
		})
	}
}

// TestExplainTokenMuxedRecipient: SEP-41's transfer accepts a MuxedAddress
// recipient, which this library does not render. The call matches, but the
// recipient is opaque, so the action is too.
func TestExplainTokenMuxedRecipient(t *testing.T) {
	sac := sacAddress(t, xdr.MustNewNativeAsset(), testnetPassphrase)
	muxed := xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeMuxedAccount, MuxedAccount: &xdr.MuxedEd25519Account{Id: 5}}
	args := []xdr.ScVal{transferArgs()[0], addrVal(muxed), i128Val(1)}
	exp := explainChecked(t, addressEntry(callInvocation(sac, "transfer", args)), WithNetwork(testnetPassphrase))
	to, _ := fieldByName(exp.Actions[0], "to")
	if exp.Confidence != ConfidenceOpaque || to.Confidence != ConfidenceOpaque || to.Value != "address(muxed_account)" {
		t.Fatalf("got %s, to = %+v", exp.Confidence, to)
	}
}

func TestExplainTokenUnderOpaqueRoot(t *testing.T) {
	sac := sacAddress(t, xdr.MustNewNativeAsset(), testnetPassphrase)
	root := callInvocation(contractAddress(testContractKey), "swap", nil, callInvocation(sac, "transfer", transferArgs()))
	exp := explainChecked(t, addressEntry(root), WithNetwork(testnetPassphrase))
	if exp.Confidence != ConfidenceOpaque || exp.Actions[0].Sub[0].Confidence != ConfidenceDecoded {
		t.Fatalf("root %s, sub %s", exp.Confidence, exp.Actions[0].Sub[0].Confidence)
	}
}

// TestExplainWithAssets: WithAssets supplies candidates; the guard still
// derives and compares each one.
func TestExplainWithAssets(t *testing.T) {
	usdcA := xdr.MustNewCreditAsset("USDC", usdcIssuerGA5Z)
	usdcB := xdr.MustNewCreditAsset("USDC", usdcIssuerGAHK)
	realUSDC := addressEntry(callInvocation(sacAddress(t, usdcA, publicPassphrase), "transfer", transferArgs()))
	lookalike := addressEntry(callInvocation(sacAddress(t, usdcB, publicPassphrase), "transfer", transferArgs()))
	malformed := xdr.Asset{Type: xdr.AssetTypeAssetTypeCreditAlphanum4}

	tests := []struct {
		name      string
		entry     xdr.SorobanAuthorizationEntry
		opts      []Option
		want      Confidence
		wantAsset string
	}{
		{"candidate_derives", realUSDC, []Option{WithNetwork(publicPassphrase), WithAssets(usdcA)}, ConfidenceDecoded, "USDC:" + usdcIssuerGA5Z},
		{"no_candidates", realUSDC, []Option{WithNetwork(publicPassphrase)}, ConfidencePartial, ""},
		{"candidate_without_network", realUSDC, []Option{WithAssets(usdcA)}, ConfidencePartial, ""},
		{"candidate_on_other_network", realUSDC, []Option{WithNetwork(testnetPassphrase), WithAssets(usdcA)}, ConfidencePartial, ""},
		{"lookalike_issuer_not_labelled", lookalike, []Option{WithNetwork(publicPassphrase), WithAssets(usdcA)}, ConfidencePartial, ""},
		// The look-alike is a real SAC of its own asset; named, it is labelled
		// with its own issuer, which keeps it distinct from USDC:GA5Z.
		{"lookalike_own_asset", lookalike, []Option{WithNetwork(publicPassphrase), WithAssets(usdcB)}, ConfidenceDecoded, "USDC:" + usdcIssuerGAHK},
		{"malformed_candidate_ignored", realUSDC, []Option{WithNetwork(publicPassphrase), WithAssets(malformed, usdcA)}, ConfidenceDecoded, "USDC:" + usdcIssuerGA5Z},
		{"accumulates", realUSDC, []Option{WithNetwork(publicPassphrase), WithAssets(usdcB), WithAssets(usdcA)}, ConfidenceDecoded, "USDC:" + usdcIssuerGA5Z},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exp := explainChecked(t, tt.entry, tt.opts...)
			a := exp.Actions[0]
			asset, hasAsset := fieldByName(a, "asset")
			if exp.Confidence != tt.want || asset.Value != tt.wantAsset || hasAsset != (tt.wantAsset != "") {
				t.Fatalf("got %s, asset %q; want %s, %q", exp.Confidence, asset.Value, tt.want, tt.wantAsset)
			}
			if tt.want == ConfidenceDecoded && !strings.HasPrefix(a.Summary, "Transfer 100.0000000 "+tt.wantAsset+" from ") {
				t.Fatalf("summary = %q", a.Summary)
			}
		})
	}
}

// TestSACDecimalsOnlyOnSACs: the host's 7 decimal places are a fact about
// Stellar Asset Contracts only. No matching call on any other contract is
// scaled, under any combination of options.
func TestSACDecimalsOnlyOnSACs(t *testing.T) {
	usdcA := xdr.MustNewCreditAsset("USDC", usdcIssuerGA5Z)
	contracts := map[string]xdr.ScAddress{
		"arbitrary":           contractAddress(testContractKey),
		"issued_XLM_impostor": sacAddress(t, xdr.MustNewCreditAsset("XLM", usdcIssuerGAHK), testnetPassphrase),
		"public_native_sac":   sacAddress(t, xdr.MustNewNativeAsset(), publicPassphrase),
		"usdc_lookalike":      sacAddress(t, xdr.MustNewCreditAsset("USDC", usdcIssuerGAHK), publicPassphrase),
	}
	optionSets := map[string][]Option{
		"none":           nil,
		"testnet":        {WithNetwork(testnetPassphrase)},
		"testnet_assets": {WithNetwork(testnetPassphrase), WithAssets(usdcA)},
		"public_assets":  {WithNetwork(publicPassphrase), WithAssets(usdcA)},
	}
	for cname, c := range contracts {
		for oname, opts := range optionSets {
			if cname == "public_native_sac" && strings.HasPrefix(oname, "public") {
				continue // it is the real native SAC on public; scaling is right there
			}
			t.Run(cname+"/"+oname, func(t *testing.T) {
				exp := explainChecked(t, addressEntry(callInvocation(c, "transfer", transferArgs())), opts...)
				amount, _ := fieldByName(exp.Actions[0], "amount")
				if amount.Value != "1000000000" || amount.Raw != "" || strings.Contains(exp.Actions[0].Summary, ".") {
					t.Fatalf("scaled on a contract that is not a derived SAC: amount %+v, summary %q", amount, exp.Actions[0].Summary)
				}
			})
		}
	}
}

func TestScaleDecimal(t *testing.T) {
	for in, want := range map[string]string{
		"0":          "0.0000000",
		"1":          "0.0000001",
		"-1":         "-0.0000001",
		"10000000":   "1.0000000",
		"1000000000": "100.0000000",
		"-123456789": "-12.3456789",
		"170141183460469231731687303715884105727":  "17014118346046923173168730371588.4105727",
		"-170141183460469231731687303715884105728": "-17014118346046923173168730371588.4105728",
		// Not an integer: returned unchanged rather than scaled or guessed.
		"":     "",
		"12.5": "12.5",
		"0x10": "0x10",
		"1e9":  "1e9",
		"--1":  "--1",
	} {
		if got := scaleDecimal(in, 7); got != want {
			t.Errorf("scaleDecimal(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestExplainErrors(t *testing.T) {
	contract := contractAddress(testContractKey)
	nilArmSub := xdr.SorobanAuthorizedInvocation{Function: xdr.SorobanAuthorizedFunction{
		Type: xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeContractFn}}

	tests := []struct {
		name  string
		entry xdr.SorobanAuthorizationEntry
		opts  []Option
		want  error
	}{
		{"unsupported_credentials", xdr.SorobanAuthorizationEntry{
			Credentials:    xdr.SorobanCredentials{Type: xdr.SorobanCredentialsType(99)},
			RootInvocation: callInvocation(contract, "f", nil)}, nil, ErrUnsupportedCredentials},
		{"unsupported_credentials_matches_soroauth", xdr.SorobanAuthorizationEntry{
			Credentials:    xdr.SorobanCredentials{Type: xdr.SorobanCredentialsType(99)},
			RootInvocation: callInvocation(contract, "f", nil)}, nil, soroauth.ErrUnsupportedCredentials},
		{"empty_sub_invocation_arm", addressEntry(callInvocation(contract, "f", nil, nilArmSub)), nil, ErrEmptyArm},
		{"empty_arg_arm", addressEntry(callInvocation(contract, "f", []xdr.ScVal{{Type: xdr.ScValTypeScvI128}})), nil, ErrEmptyArm},
		{"depth_limit_in_tree", addressEntry(callInvocation(contract, "f", nil,
			callInvocation(contract, "g", nil, callInvocation(contract, "h", nil)))), []Option{WithMaxDepth(2)}, ErrDepthLimit},
		{"depth_limit_in_args", addressEntry(callInvocation(contract, "f", []xdr.ScVal{nested(3)})), []Option{WithMaxDepth(3)}, ErrDepthLimit},
		{"node_limit", addressEntry(callInvocation(contract, "f", []xdr.ScVal{u32Val(1), u32Val(2)})), []Option{WithMaxNodes(2)}, ErrNodeLimit},
		{"node_limit_in_delegates", delegatesEntry(callInvocation(contract, "f", nil)), []Option{WithMaxNodes(3)}, ErrNodeLimit},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Explain(tt.entry, tt.opts...)
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if !strings.HasPrefix(err.Error(), "explain: ") {
				t.Fatalf("error %q is not wrapped with the package prefix", err)
			}
		})
	}
}

func TestExplainLimitsFitExactly(t *testing.T) {
	contract := contractAddress(testContractKey)
	// Root at depth 1, its argument at depth 2, nested(3) reaching depth 4.
	if _, err := Explain(addressEntry(callInvocation(contract, "f", []xdr.ScVal{nested(3)})), WithMaxDepth(4)); err != nil {
		t.Fatalf("depth 4 under limit 4: %v", err)
	}
	// One invocation plus two arguments is three nodes.
	if _, err := Explain(addressEntry(callInvocation(contract, "f", []xdr.ScVal{u32Val(1), u32Val(2)})), WithMaxNodes(3)); err != nil {
		t.Fatalf("3 nodes under limit 3: %v", err)
	}
}

func TestExplainInvalidOptions(t *testing.T) {
	entry := addressEntry(callInvocation(contractAddress(testContractKey), "f", nil))
	for name, opt := range map[string]Option{"depth": WithMaxDepth(0), "nodes": WithMaxNodes(-1)} {
		t.Run(name, func(t *testing.T) {
			if _, err := Explain(entry, opt); err == nil {
				t.Fatal("accepted a non-positive limit")
			}
		})
	}
}

func TestArgumentsShownRaw(t *testing.T) {
	for n, want := range map[int]string{
		0: "the call passes no arguments",
		1: "its 1 argument is shown as a raw value",
		2: "its 2 arguments are shown as raw values",
	} {
		if got := argumentsShownRaw(n); got != want {
			t.Errorf("argumentsShownRaw(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestExplainHundredArguments(t *testing.T) {
	args := make([]xdr.ScVal, 100)
	for i := range args {
		args[i] = u32Val(uint32(i))
	}
	exp := explainChecked(t, addressEntry(callInvocation(contractAddress(testContractKey), "wide", args)))
	if len(exp.Actions[0].Fields) != 103 || !strings.HasSuffix(exp.Actions[0].Summary, "with 100 arguments") {
		t.Fatalf("fields = %d, summary = %q", len(exp.Actions[0].Fields), exp.Actions[0].Summary)
	}
}

func TestExplainDeterministic(t *testing.T) {
	entry := delegatesEntry(callInvocation(contractAddress(testContractKey), "do_thing",
		[]xdr.ScVal{mapVal(xdr.ScMapEntry{Key: symVal("b"), Val: symVal("bad sym")}, xdr.ScMapEntry{Key: symVal("a"), Val: u32Val(1)})}))
	first := explainChecked(t, entry)
	for i := 0; i < 50; i++ {
		again := explainChecked(t, entry)
		if strings.Join(again.Unexplained, "|") != strings.Join(first.Unexplained, "|") || again.Actions[0].Summary != first.Actions[0].Summary {
			t.Fatal("two runs over the same entry differ")
		}
	}
}

// TestWithAssetsCopiesInput: changing the caller's slice after building the
// option must not change what Explain derives against.
func TestWithAssetsCopiesInput(t *testing.T) {
	usdcA := xdr.MustNewCreditAsset("USDC", usdcIssuerGA5Z)
	entry := addressEntry(callInvocation(sacAddress(t, usdcA, publicPassphrase), "transfer", transferArgs()))
	assets := []xdr.Asset{usdcA}
	opt := WithAssets(assets...)
	assets[0] = xdr.MustNewNativeAsset()
	exp := explainChecked(t, entry, WithNetwork(publicPassphrase), opt)
	if exp.Confidence != ConfidenceDecoded {
		t.Fatalf("confidence %s: WithAssets kept a reference to the caller's slice", exp.Confidence)
	}
}

// TestExplainCreateContractRefusals covers the contract-creation paths that
// refuse rather than render: a nil union arm anywhere in the host function,
// its preimage, its executable or its deployer address, an unknown preimage
// type, and a constructor argument that cannot be read. Each must come back
// as an error, never as a creation action with a field quietly missing.
func TestExplainCreateContractRefusals(t *testing.T) {
	deployer := accountAddress(testAccountKey)
	wasm := xdr.ContractExecutable{Type: xdr.ContractExecutableTypeContractExecutableWasm, WasmHash: &xdr.Hash{0x77}}
	fromAddress := xdr.ContractIdPreimage{
		Type:        xdr.ContractIdPreimageTypeContractIdPreimageFromAddress,
		FromAddress: &xdr.ContractIdPreimageFromAddress{Address: deployer, Salt: xdr.Uint256{0x5a}},
	}
	v1 := func(pre xdr.ContractIdPreimage, exe xdr.ContractExecutable) xdr.SorobanAuthorizedInvocation {
		return xdr.SorobanAuthorizedInvocation{Function: xdr.SorobanAuthorizedFunction{
			Type:                 xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeCreateContractHostFn,
			CreateContractHostFn: &xdr.CreateContractArgs{ContractIdPreimage: pre, Executable: exe},
		}}
	}

	tests := []struct {
		name string
		root xdr.SorobanAuthorizedInvocation
		want error // nil means any error, checked for the package prefix
	}{
		{"nil_create_contract_host_fn", xdr.SorobanAuthorizedInvocation{Function: xdr.SorobanAuthorizedFunction{
			Type: xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeCreateContractHostFn}}, ErrEmptyArm},
		{"nil_create_contract_v2_host_fn", xdr.SorobanAuthorizedInvocation{Function: xdr.SorobanAuthorizedFunction{
			Type: xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeCreateContractV2HostFn}}, ErrEmptyArm},
		{"nil_from_address", v1(xdr.ContractIdPreimage{Type: xdr.ContractIdPreimageTypeContractIdPreimageFromAddress}, wasm), ErrEmptyArm},
		{"nil_from_asset", v1(xdr.ContractIdPreimage{Type: xdr.ContractIdPreimageTypeContractIdPreimageFromAsset}, wasm), ErrEmptyArm},
		{"nil_wasm_hash_from_address", v1(fromAddress, xdr.ContractExecutable{Type: xdr.ContractExecutableTypeContractExecutableWasm}), ErrEmptyArm},
		{"nil_wasm_hash_from_asset", v1(xdr.ContractIdPreimage{
			Type:      xdr.ContractIdPreimageTypeContractIdPreimageFromAsset,
			FromAsset: func() *xdr.Asset { a := xdr.MustNewNativeAsset(); return &a }(),
		}, xdr.ContractExecutable{Type: xdr.ContractExecutableTypeContractExecutableWasm}), ErrEmptyArm},
		{"deployer_address_nil_arm", v1(xdr.ContractIdPreimage{
			Type: xdr.ContractIdPreimageTypeContractIdPreimageFromAddress,
			FromAddress: &xdr.ContractIdPreimageFromAddress{
				Address: xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeAccount}},
		}, wasm), nil},
		{"unknown_function_type", xdr.SorobanAuthorizedInvocation{Function: xdr.SorobanAuthorizedFunction{
			Type: xdr.SorobanAuthorizedFunctionType(99)}}, nil},
		{"unknown_preimage_type", v1(xdr.ContractIdPreimage{Type: xdr.ContractIdPreimageType(99)}, wasm), nil},
		{"unreadable_constructor_arg", createInvocation(deployer, []xdr.ScVal{{Type: xdr.ScValTypeScvU64}}), ErrEmptyArm},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exp, err := Explain(addressEntry(tt.root))
			if err == nil {
				t.Fatalf("Explain succeeded with %+v; want an error", exp)
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if !strings.HasPrefix(err.Error(), "explain: ") {
				t.Fatalf("error %q is not wrapped with the package prefix", err)
			}
		})
	}
}

// TestExplainDeployFromAsset covers the asset-preimage creation forms beyond
// the plain native SAC deployment: only the stellar_asset executable is
// described as deploying the asset's own contract, and an asset code that
// cannot be printed safely is shown as unrenderable and opaque, never echoed.
func TestExplainDeployFromAsset(t *testing.T) {
	escaped := xdr.Asset{Type: xdr.AssetTypeAssetTypeCreditAlphanum4, AlphaNum4: &xdr.AlphaNum4{
		AssetCode: xdr.AssetCode4{'U', 0x1b, 'D', 'C'}, Issuer: xdr.MustAddress(usdcIssuerGA5Z)}}
	usdc := xdr.MustNewCreditAsset("USDC", usdcIssuerGA5Z)
	wasm := xdr.ContractExecutable{Type: xdr.ContractExecutableTypeContractExecutableWasm, WasmHash: &xdr.Hash{0x77}}
	withExecutable := func(a xdr.Asset, exe xdr.ContractExecutable) xdr.SorobanAuthorizedInvocation {
		inv := deploySACInvocation(a)
		inv.Function.CreateContractHostFn.Executable = exe
		return inv
	}

	tests := []struct {
		name        string
		root        xdr.SorobanAuthorizedInvocation
		want        Confidence
		wantSummary string
	}{
		{"issued_sac", deploySACInvocation(usdc), ConfidenceDecoded,
			"Deploy the Stellar Asset Contract for USDC:" + usdcIssuerGA5Z + " (stellar_asset)"},
		{"asset_preimage_with_wasm", withExecutable(usdc, wasm), ConfidenceDecoded,
			"Create a contract from asset USDC:" + usdcIssuerGA5Z + ", running wasm 77" + strings.Repeat("00", 31)},
		{"asset_preimage_with_external_ref", withExecutable(usdc,
			xdr.ContractExecutable{Type: xdr.ContractExecutableTypeContractExecutableExternalRef,
				ExternalRef: &xdr.ContractExecutableExternalRef{ExecutableOwner: accountAddress(otherKey), Tag: "t"}}), ConfidenceOpaque,
			"Create a contract from asset USDC:" + usdcIssuerGA5Z + ", running external_ref"},
		{"unrenderable_asset_code", deploySACInvocation(escaped), ConfidenceOpaque,
			"Deploy the Stellar Asset Contract for unrenderable asset (stellar_asset)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exp := explainChecked(t, addressEntry(tt.root))
			a := exp.Actions[0]
			if exp.Confidence != tt.want || a.Kind != ActionCreateContract {
				t.Fatalf("got %s %s, want %s create_contract; %+v", exp.Confidence, a.Kind, tt.want, exp)
			}
			if a.Summary != tt.wantSummary {
				t.Fatalf("summary = %q\nwant      %q", a.Summary, tt.wantSummary)
			}
			if strings.ContainsRune(a.Summary, 0x1b) {
				t.Fatalf("summary carries a control byte: %q", a.Summary)
			}
		})
	}
}

// TestExplainEmptyArmMatchesSentinel: ErrEmptyArm is documented for a nil
// arm such as a contract call with a nil ContractFn. soroauth.Inspect refuses
// the arms it reads with errors that match no sentinel, so before this test
// a nil root ContractFn failed errors.Is(err, ErrEmptyArm) while the same nil
// arm in a sub-invocation passed it, and an account address with a nil key
// panicked inside Inspect. Every case must now return ErrEmptyArm, naming the
// arm, without panicking.
func TestExplainEmptyArmMatchesSentinel(t *testing.T) {
	contract := contractAddress(testContractKey)
	call := callInvocation(contract, "f", nil)
	noContractID := xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract}
	noAccountID := xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeAccount}
	noKey := xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeAccount, AccountId: &xdr.AccountId{Type: xdr.PublicKeyTypePublicKeyTypeEd25519}}
	nilRoot := xdr.SorobanAuthorizedInvocation{Function: xdr.SorobanAuthorizedFunction{
		Type: xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeContractFn}}

	withCredsAddress := func(a xdr.ScAddress) xdr.SorobanAuthorizationEntry {
		e := addressEntry(call)
		e.Credentials.Address.Address = a
		return e
	}
	withDelegate := func(a xdr.ScAddress, nestedDepth int) xdr.SorobanAuthorizationEntry {
		e := delegatesEntry(call)
		d := &e.Credentials.AddressWithDelegates.Delegates[0]
		for range nestedDepth {
			d = &d.NestedDelegates[0]
		}
		d.Address = a
		return e
	}
	deployFrom := func(a xdr.ScAddress) xdr.SorobanAuthorizedInvocation {
		inv := createInvocation(contract, nil)
		inv.Function.CreateContractHostFn.ContractIdPreimage.FromAddress.Address = a
		return inv
	}

	tests := []struct {
		name  string
		entry xdr.SorobanAuthorizationEntry
		arm   string
	}{
		{"nil_root_contract_fn", addressEntry(nilRoot), "contract_fn"},
		{"nil_root_contract_fn_source_account", sourceAccountEntry(nilRoot), "contract_fn"},
		{"nil_address_credentials", xdr.SorobanAuthorizationEntry{Credentials: xdr.SorobanCredentials{
			Type: xdr.SorobanCredentialsTypeSorobanCredentialsAddress}, RootInvocation: call}, "address credentials"},
		{"nil_address_v2_credentials", xdr.SorobanAuthorizationEntry{Credentials: xdr.SorobanCredentials{
			Type: xdr.SorobanCredentialsTypeSorobanCredentialsAddressV2}, RootInvocation: call}, "address_v2 credentials"},
		{"nil_address_with_delegates_credentials", xdr.SorobanAuthorizationEntry{Credentials: xdr.SorobanCredentials{
			Type: xdr.SorobanCredentialsTypeSorobanCredentialsAddressWithDelegates}, RootInvocation: call}, "address_with_delegates credentials"},
		{"credentials_contract_no_id", withCredsAddress(noContractID), "credentials address contract"},
		{"credentials_account_no_id", withCredsAddress(noAccountID), "credentials address account"},
		{"credentials_account_no_key", withCredsAddress(noKey), "credentials address account ed25519"},
		{"delegate_no_id", withDelegate(noContractID, 0), "delegate address contract"},
		{"nested_delegate_no_key", withDelegate(noKey, 1), "delegate address account ed25519"},
		{"root_contract_no_id", addressEntry(callInvocation(noContractID, "f", nil)), "contract address contract"},
		{"root_contract_account_no_key", addressEntry(callInvocation(noKey, "f", nil)), "contract address account ed25519"},
		{"sub_contract_no_id", addressEntry(callInvocation(contract, "f", nil, callInvocation(noContractID, "g", nil))), "contract address contract"},
		{"sub_contract_account_no_key", addressEntry(callInvocation(contract, "f", nil, callInvocation(noKey, "g", nil))), "contract address account ed25519"},
		{"deployer_no_key", addressEntry(deployFrom(noKey)), "deployer address account ed25519"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// These entries cannot be marshalled (the SDK's encoder
			// dereferences the missing arm), which is why decoded XDR never
			// produces them, so there are no bytes to compare for mutation.
			_, err := Explain(tt.entry)
			if !errors.Is(err, ErrEmptyArm) {
				t.Fatalf("err = %v, want ErrEmptyArm", err)
			}
			if msg := err.Error(); !strings.HasPrefix(msg, "explain: ") || !strings.HasSuffix(msg, "union arm is empty: "+tt.arm) {
				t.Fatalf("error %q does not name arm %q", msg, tt.arm)
			}
		})
	}
}

// TestExplainEmptyAddressArgumentIsOpaque: an argument address with its
// payload missing renders opaque, like other unrendered addresses, rather
// than panicking inside FormatAddress.
func TestExplainEmptyAddressArgumentIsOpaque(t *testing.T) {
	noKey := xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeAccount, AccountId: &xdr.AccountId{Type: xdr.PublicKeyTypePublicKeyTypeEd25519}}
	exp, err := Explain(addressEntry(callInvocation(contractAddress(testContractKey), "f", []xdr.ScVal{addrVal(noKey)})))
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, exp)
	if exp.Confidence != ConfidenceOpaque {
		t.Fatalf("confidence %s, want opaque", exp.Confidence)
	}
	for _, f := range exp.Actions[0].Fields {
		if f.Value == "address(account)" && f.Confidence == ConfidenceOpaque {
			return
		}
	}
	t.Fatalf("no opaque address(account) field in %+v", exp.Actions[0].Fields)
}

// TestExplainDelegateDepthRefusedBeforeInspect: Inspect walks delegates
// without a depth bound, so Explain refuses delegates nested past its depth
// limit before calling it, with the same error explainDelegates gives.
func TestExplainDelegateDepthRefusedBeforeInspect(t *testing.T) {
	entry := delegatesEntry(callInvocation(contractAddress(testContractKey), "f", nil))
	// delegatesEntry nests to depth 2.
	if _, err := Explain(entry, WithMaxDepth(1)); !errors.Is(err, ErrDepthLimit) {
		t.Fatalf("depth 2 under limit 1: err = %v, want ErrDepthLimit", err)
	}
	if _, err := Explain(entry, WithMaxDepth(2)); err != nil {
		t.Fatalf("depth 2 under limit 2: %v", err)
	}
}

// TestExplainNonEmptyRefusalNotEmptyArm: the arm check must not claim
// ErrEmptyArm for a refusal that has nothing to do with an empty arm, such
// as an address kind FormatAddress does not support.
func TestExplainNonEmptyRefusalNotEmptyArm(t *testing.T) {
	pool := xdr.PoolId{0x01}
	lp := xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeLiquidityPool, LiquidityPoolId: &pool}
	tests := map[string]xdr.SorobanAuthorizationEntry{
		"root_contract_is_pool": addressEntry(callInvocation(lp, "f", nil)),
		"sub_contract_is_pool":  addressEntry(callInvocation(contractAddress(testContractKey), "f", nil, callInvocation(lp, "g", nil))),
		"unknown_root_function": addressEntry(xdr.SorobanAuthorizedInvocation{Function: xdr.SorobanAuthorizedFunction{Type: 77}}),
	}
	for name, entry := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := Explain(entry)
			if err == nil {
				t.Fatal("explained an entry Inspect or the walk should refuse")
			}
			if errors.Is(err, ErrEmptyArm) {
				t.Fatalf("err = %v matches ErrEmptyArm, but no arm is empty", err)
			}
		})
	}
}

// TestExplainKnownAndNamedLimits: a call the registry recognises, or one
// a spec names, is still bounded by the depth and node limits. Hitting a
// limit part-way through its arguments is an error, never a half-rendered
// action. Each case stops at a different argument, so each covers a
// different refusal in explainKnown or explainNamed.
func TestExplainKnownAndNamedLimits(t *testing.T) {
	nativeSAC := sacAddress(t, xdr.MustNewNativeAsset(), testnetPassphrase)
	transfer := addressEntry(callInvocation(nativeSAC, "transfer", transferArgs()))

	arbitrary := contractAddress(testContractKey)
	arbitraryID, err := soroauth.FormatAddress(arbitrary)
	if err != nil {
		t.Fatal(err)
	}
	named := addressEntry(callInvocation(arbitrary, "set", []xdr.ScVal{u32Val(1), u32Val(2)}))
	specs := WithSpecs(map[string]spec.Spec{arbitraryID: builtSpec(t,
		specFn("set", specIn("a", xdr.ScSpecTypeScSpecTypeU32), specIn("b", xdr.ScSpecTypeScSpecTypeU32)))})

	tests := []struct {
		name  string
		entry xdr.SorobanAuthorizationEntry
		opts  []Option
		want  error
	}{
		// One node for the invocation, one each for from and to, one for
		// the amount: two nodes stop at "to", three stop at the amount.
		{"known_address_over_node_limit", transfer, []Option{WithNetwork(testnetPassphrase), WithMaxNodes(2)}, ErrNodeLimit},
		{"known_amount_over_node_limit", transfer, []Option{WithNetwork(testnetPassphrase), WithMaxNodes(3)}, ErrNodeLimit},
		{"known_unidentified_amount_over_node_limit", transfer, []Option{WithMaxNodes(3)}, ErrNodeLimit},
		{"known_argument_over_depth_limit", transfer, []Option{WithNetwork(testnetPassphrase), WithMaxDepth(1)}, ErrDepthLimit},
		{"named_argument_over_node_limit", named, []Option{specs, WithMaxNodes(2)}, ErrNodeLimit},
		{"named_argument_over_depth_limit", named, []Option{specs, WithMaxDepth(1)}, ErrDepthLimit},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exp, err := Explain(tt.entry, tt.opts...)
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if !strings.HasPrefix(err.Error(), "explain: ") {
				t.Fatalf("error %q is not wrapped with the package prefix", err)
			}
			if len(exp.Actions) != 0 || exp.Confidence != "" {
				t.Fatalf("a refused entry returned a rendering: %+v", exp)
			}
		})
	}

	// The same calls fit when the limits allow every argument, so the
	// cases above fail because of the limit and not for another reason.
	for name, opts := range map[string][]Option{
		"known": {WithNetwork(testnetPassphrase), WithMaxNodes(4), WithMaxDepth(2)},
		"named": {specs, WithMaxNodes(3), WithMaxDepth(2)},
	} {
		t.Run(name+"_fits", func(t *testing.T) {
			entry := transfer
			if name == "named" {
				entry = named
			}
			exp := explainChecked(t, entry, opts...)
			if want := map[string]ActionKind{"known": "token_transfer", "named": ActionInvokeContract}[name]; exp.Actions[0].Kind != want {
				t.Fatalf("kind %s, want %s", exp.Actions[0].Kind, want)
			}
			if _, ok := fieldByName(exp.Actions[0], "arg[0]:a"); name == "named" && !ok {
				t.Fatalf("the spec did not name the arguments: %+v", exp.Actions[0].Fields)
			}
		})
	}
}

// TestExplainKnownLimitOnLastArgument: every SEP-41 signature ends in an
// amount or a ledger, and charging that scalar re-trips a limit already hit
// by an earlier address, which would hide a dropped error from the address.
// A signature ending in an address (CAP-46-6's set_admin, for one) has no
// such backstop, so this swaps one in and requires the address's own limit
// error to stop the call.
func TestExplainKnownLimitOnLastArgument(t *testing.T) {
	saved := registry
	t.Cleanup(func() { registry = saved })
	registry = interfaces.New(interfaces.Signature{
		Interface: "test", Kind: "test_set_admin", Function: "set_admin",
		Params: []interfaces.Param{{Name: "new_admin", Type: interfaces.ArgAddress}},
		// Templates kept to words summaryVocabulary already allows; the
		// wording is not under test here.
		AssetSummary: "{asset} to {new_admin}",
		Summary:      "{contract} to {new_admin}",
	})
	nativeSAC := sacAddress(t, xdr.MustNewNativeAsset(), testnetPassphrase)
	entry := addressEntry(callInvocation(nativeSAC, "set_admin", []xdr.ScVal{addrVal(accountAddress(otherKey))}))

	if exp := explainChecked(t, entry, WithNetwork(testnetPassphrase), WithMaxNodes(2)); exp.Actions[0].Kind != "test_set_admin" {
		t.Fatalf("the swapped-in signature did not match: %+v", exp.Actions[0])
	}
	for name, opt := range map[string]Option{"nodes": WithMaxNodes(1), "depth": WithMaxDepth(1)} {
		t.Run(name, func(t *testing.T) {
			exp, err := Explain(entry, WithNetwork(testnetPassphrase), opt)
			if !errors.Is(err, ErrNodeLimit) && !errors.Is(err, ErrDepthLimit) {
				t.Fatalf("err = %v, want a limit error; got %+v", err, exp)
			}
			if len(exp.Actions) != 0 {
				t.Fatalf("a refused entry returned a rendering: %+v", exp)
			}
		})
	}
}

// TestExplainNamedCarriesValueNotes: when a spec-named argument's value is
// itself not understood, the reason reaches Unexplained, attributed to the
// argument, and the action floors to that value's confidence.
func TestExplainNamedCarriesValueNotes(t *testing.T) {
	arbitrary := contractAddress(testContractKey)
	arbitraryID, err := soroauth.FormatAddress(arbitrary)
	if err != nil {
		t.Fatal(err)
	}
	specs := WithSpecs(map[string]spec.Spec{arbitraryID: builtSpec(t,
		specFn("put", specIn("key", xdr.ScSpecTypeScSpecTypeVal)))})
	entry := addressEntry(callInvocation(arbitrary, "put", []xdr.ScVal{symVal("a\x1bb")}))

	exp := explainChecked(t, entry, specs)
	a := exp.Actions[0]
	if _, ok := fieldByName(a, "arg[0]:key"); !ok {
		t.Fatalf("the spec did not name the argument: %+v", a.Fields)
	}
	if a.Confidence != ConfidenceOpaque || exp.Confidence != ConfidenceOpaque {
		t.Fatalf("confidence action %s, explanation %s; an opaque value must floor the call", a.Confidence, exp.Confidence)
	}
	prefix := "Argument 0 of put on " + arbitraryID + ": "
	found := false
	for _, n := range exp.Unexplained {
		if strings.HasPrefix(n, prefix) && len(n) > len(prefix) {
			found = true
		}
	}
	if !found {
		t.Fatalf("the value's note did not reach Unexplained: %q", exp.Unexplained)
	}
}

// TestExplainExpirationZeroNote: an address-credentials entry whose
// expiration ledger is 0 says what 0 means, and nothing else does. The
// source-account arm carries no expiration, so its zero is not the same fact
// and gets no note. A note never moves confidence.
func TestExplainExpirationZeroNote(t *testing.T) {
	call := callInvocation(contractAddress(testContractKey), "do_thing", []xdr.ScVal{u32Val(1)})
	zeroAddress := addressEntry(call)
	zeroAddress.Credentials.Address.SignatureExpirationLedger = 0
	zeroDelegates := delegatesEntry(call)
	zeroDelegates.Credentials.AddressWithDelegates.AddressCredentials.SignatureExpirationLedger = 0

	tests := []struct {
		name     string
		entry    xdr.SorobanAuthorizationEntry
		wantNote bool
	}{
		{"address arm, expiration 0", zeroAddress, true},
		{"address arm, expiration 1234567", addressEntry(call), false},
		{"delegates arm, expiration 0", zeroDelegates, true},
		{"delegates arm, expiration 99", delegatesEntry(call), false},
		{"source account", sourceAccountEntry(call), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			exp := explainChecked(t, tc.entry)
			got := len(exp.Notes) == 1 && exp.Notes[0] == ExpirationZeroNote
			if got != tc.wantNote || (!tc.wantNote && len(exp.Notes) != 0) {
				t.Errorf("notes = %q, want the expiration note: %v", exp.Notes, tc.wantNote)
			}
			if exp.Confidence != ConfidenceOpaque {
				t.Errorf("confidence = %s, want opaque: a note must not move it", exp.Confidence)
			}
			for i := range exp.Delegates {
				if len(exp.Delegates[i].Notes) != 0 {
					t.Errorf("delegate %d carries notes %q; a delegate has no expiration of its own", i, exp.Delegates[i].Notes)
				}
			}
		})
	}
}
