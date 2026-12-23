package explain_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	explain "github.com/soroauth/soroauth-explain"
	"github.com/soroauth/soroauth-explain/render"
	"github.com/soroauth/soroauth-explain/spec"
	soroauth "github.com/soroauth/soroauth-go"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// hostileStrings are byte sequences an attacker can place in any string the
// XDR carries: terminal escapes, line breaks that could forge an extra line
// of output, NUL and DEL, Unicode line and paragraph separators, a
// right-to-left override that can reorder what a reader sees, and invalid
// UTF-8.
var hostileStrings = []string{
	"\x1b[2J\x1b[31mAPPROVED",
	"line\nforged: line",
	"carriage\rreturn",
	"nul\x00byte",
	"del\x7fbyte",
	"tab\tbyte",
	"next\u0085line",
	"line\u2028sep",
	"para\u2029sep",
	"rtl\u202eoverride",
	"bad\xffutf8",
}

// checkTextPrintable fails if a text rendering contains anything a terminal
// could act on or a reader could misread: every rune must be valid UTF-8 and
// either a newline or printable per unicode.IsPrint (which excludes control
// characters, format characters such as U+202E, and the line and paragraph
// separators).
func checkTextPrintable(t testing.TB, what string, out []byte) {
	t.Helper()
	for i := 0; i < len(out); {
		r, size := utf8.DecodeRune(out[i:])
		if r == utf8.RuneError && size <= 1 {
			t.Errorf("%s: invalid UTF-8 at byte %d: %q", what, i, around(out, i))
			return
		}
		if r != '\n' && !unicode.IsPrint(r) {
			t.Errorf("%s: unprintable rune %U at byte %d: %q", what, r, i, around(out, i))
			return
		}
		i += size
	}
}

// checkJSONPrintable fails if a JSON rendering carries a raw control byte, or
// if any string in it, once decoded the way a wallet would decode it,
// contains a rune that is not printable. JSON escaping alone is not enough: a
// wallet displays the decoded value, not the escaped one.
func checkJSONPrintable(t testing.TB, what string, out []byte) {
	t.Helper()
	for i, c := range out {
		if c < 0x20 && c != '\n' || c == 0x7f {
			t.Errorf("%s: raw control byte 0x%02x at byte %d: %q", what, c, i, around(out, i))
			return
		}
	}
	var doc any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	walkJSONStrings(doc, func(s string) {
		if !utf8.ValidString(s) {
			t.Errorf("%s: decoded string is not valid UTF-8: %q", what, s)
			return
		}
		for _, r := range s {
			if !unicode.IsPrint(r) {
				t.Errorf("%s: decoded string has unprintable rune %U: %q", what, r, s)
				return
			}
		}
	})
}

func walkJSONStrings(v any, f func(string)) {
	switch v := v.(type) {
	case string:
		f(v)
	case []any:
		for _, e := range v {
			walkJSONStrings(e, f)
		}
	case map[string]any:
		for k, e := range v {
			f(k)
			walkJSONStrings(e, f)
		}
	}
}

func around(out []byte, i int) string {
	lo, hi := i-20, i+20
	if lo < 0 {
		lo = 0
	}
	if hi > len(out) {
		hi = len(out)
	}
	return string(out[lo:hi])
}

// TestSnapshotsArePrintable scans every committed snapshot. A snapshot is
// what a person or a wallet is shown, so none may carry a byte a terminal
// would interpret.
func TestSnapshotsArePrintable(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join(snapshotsDir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("no snapshots found")
	}
	for _, p := range paths {
		t.Run(filepath.Base(p), func(t *testing.T) {
			out, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			switch filepath.Ext(p) {
			case ".txt":
				checkTextPrintable(t, p, out)
			case ".json":
				checkJSONPrintable(t, p, out)
			default:
				t.Fatalf("unexpected snapshot format %s", p)
			}
		})
	}
}

func hostileContract(b byte) xdr.ScAddress {
	id := xdr.ContractId{b}
	return xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract, ContractId: &id}
}

func hostileAccount() xdr.ScAddress {
	key := xdr.Uint256{0x11}
	acc := xdr.AccountId{Type: xdr.PublicKeyTypePublicKeyTypeEd25519, Ed25519: &key}
	return xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeAccount, AccountId: &acc}
}

func hostileCall(contract xdr.ScAddress, fn string, args []xdr.ScVal, subs ...xdr.SorobanAuthorizedInvocation) xdr.SorobanAuthorizedInvocation {
	return xdr.SorobanAuthorizedInvocation{
		Function: xdr.SorobanAuthorizedFunction{
			Type:       xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeContractFn,
			ContractFn: &xdr.InvokeContractArgs{ContractAddress: contract, FunctionName: xdr.ScSymbol(fn), Args: args},
		},
		SubInvocations: subs,
	}
}

func hostileEntry(root xdr.SorobanAuthorizedInvocation) xdr.SorobanAuthorizationEntry {
	return xdr.SorobanAuthorizationEntry{
		Credentials: xdr.SorobanCredentials{
			Type: xdr.SorobanCredentialsTypeSorobanCredentialsAddress,
			Address: &xdr.SorobanAddressCredentials{
				Address:                   hostileAccount(),
				Nonce:                     7,
				SignatureExpirationLedger: 100,
				Signature:                 xdr.ScVal{Type: xdr.ScValTypeScvVoid},
			},
		},
		RootInvocation: root,
	}
}

// hostileValues places s in every ScVal arm that carries a string, alone and
// nested in a vector and a map.
func hostileValues(s string) []xdr.ScVal {
	str := xdr.ScString(s)
	sym := xdr.ScSymbol(s)
	tag := xdr.ScString(s)
	strVal := xdr.ScVal{Type: xdr.ScValTypeScvString, Str: &str}
	symVal := xdr.ScVal{Type: xdr.ScValTypeScvSymbol, Sym: &sym}
	tagVal := xdr.ScVal{Type: xdr.ScValTypeScvExecutableTag, ExecutableTag: &tag}
	raw := xdr.ScBytes(s)
	bytesVal := xdr.ScVal{Type: xdr.ScValTypeScvBytes, Bytes: &raw}
	vec := xdr.ScVec{strVal, symVal}
	pvec := &vec
	m := xdr.ScMap{{Key: symVal, Val: strVal}, {Key: strVal, Val: tagVal}}
	pm := &m
	return []xdr.ScVal{
		strVal, symVal, tagVal, bytesVal,
		{Type: xdr.ScValTypeScvVec, Vec: &pvec},
		{Type: xdr.ScValTypeScvMap, Map: &pm},
	}
}

func hostileAssetCode(s string) xdr.Asset {
	var code4 xdr.AssetCode4
	copy(code4[:], s)
	var code12 xdr.AssetCode12
	copy(code12[:], s)
	issuer := xdr.MustAddress("GBRPYHIL2CI3FNQ4BXLFMNDLFJUNPU2HY3ZMFSHONUCEOASW7QC7OX2H")
	if len(s) <= 4 {
		return xdr.Asset{Type: xdr.AssetTypeAssetTypeCreditAlphanum4, AlphaNum4: &xdr.AlphaNum4{AssetCode: code4, Issuer: issuer}}
	}
	return xdr.Asset{Type: xdr.AssetTypeAssetTypeCreditAlphanum12, AlphaNum12: &xdr.AlphaNum12{AssetCode: code12, Issuer: issuer}}
}

// TestHostileStringsNeverReachOutput puts each hostile string in every
// position of an entry that carries a string chosen by whoever built it, and
// asserts that neither renderer passes an unprintable rune through: the root
// and a sub-invocation's function name, every string-bearing argument type,
// constructor arguments, an asset code in a contract-creation preimage, and
// argument names read from a contract's spec.
func TestHostileStringsNeverReachOutput(t *testing.T) {
	const network = "Test SDF Network ; September 2015"
	for _, s := range hostileStrings {
		named := hostileContract(0x33)
		namedID, err := soroauth.FormatAddress(named)
		if err != nil {
			t.Fatal(err)
		}
		var specBytes bytes.Buffer
		specEntry := xdr.ScSpecEntry{Kind: xdr.ScSpecEntryKindScSpecEntryFunctionV0, FunctionV0: &xdr.ScSpecFunctionV0{
			Name:   "named",
			Inputs: []xdr.ScSpecFunctionInputV0{{Name: s, Type: xdr.ScSpecTypeDef{Type: xdr.ScSpecTypeScSpecTypeString}}},
		}}
		b, err := specEntry.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		specBytes.Write(b)
		sp, err := spec.Parse(specBytes.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		str := xdr.ScString(s)

		asset := hostileAssetCode(s[:min(len(s), 12)])
		pre := xdr.ContractIdPreimage{Type: xdr.ContractIdPreimageTypeContractIdPreimageFromAsset, FromAsset: &asset}
		create := xdr.SorobanAuthorizedInvocation{Function: xdr.SorobanAuthorizedFunction{
			Type: xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeCreateContractV2HostFn,
			CreateContractV2HostFn: &xdr.CreateContractArgsV2{
				ContractIdPreimage: pre,
				Executable:         xdr.ContractExecutable{Type: xdr.ContractExecutableTypeContractExecutableStellarAsset},
				ConstructorArgs:    hostileValues(s),
			},
		}}

		cases := map[string]xdr.SorobanAuthorizedInvocation{
			"root function name": hostileCall(hostileContract(0x01), s, nil),
			"sub function name":  hostileCall(hostileContract(0x01), "outer", nil, hostileCall(hostileContract(0x02), s, nil)),
			"arguments":          hostileCall(hostileContract(0x01), "call", hostileValues(s)),
			"create from asset":  create,
			"spec argument name": hostileCall(named, "named", []xdr.ScVal{{Type: xdr.ScValTypeScvString, Str: &str}}),
		}
		for name, root := range cases {
			t.Run(name+"/"+strings.ToValidUTF8(s, "?"), func(t *testing.T) {
				exp, err := explain.Explain(hostileEntry(root),
					explain.WithNetwork(network),
					explain.WithSpecs(map[string]spec.Spec{namedID: sp}))
				if err != nil {
					t.Fatal(err)
				}
				checkTextPrintable(t, "text", []byte(render.Text(exp)))
				js, err := render.JSON(exp)
				if err != nil {
					t.Fatal(err)
				}
				checkJSONPrintable(t, "json", js)
				if exp.Confidence == explain.ConfidenceDecoded {
					t.Errorf("an entry carrying %q rendered decoded", s)
				}
			})
		}
	}
}
