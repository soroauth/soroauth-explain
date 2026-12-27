package snapshot

import (
	"strings"
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/soroauth/soroauth-explain/internal/xdrlimit"
)

// TestIndexEscapesCells: a source carrying a pipe or a newline must not
// break the table, and a passphrase that is not a known network is shown
// whole rather than named.
func TestIndexEscapesCells(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"a|b", `a\|b`},
		{"line one\nline two", "line one line two"},
		{`back\slash`, `back\\slash`},
	} {
		if got := cell(c.in); got != c.want {
			t.Errorf("cell(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if got := networkName("Some Private Net | 2026"); got != `Some Private Net \| 2026` {
		t.Errorf("networkName = %q", got)
	}
}

// TestIndexRefusesUndecodableEntry: a broken fixture is an error, not a row.
func TestIndexRefusesUndecodableEntry(t *testing.T) {
	_, err := Index([]Entry{{Name: "broken", EntryXDR: "not base64"}})
	if err == nil || !strings.Contains(err.Error(), "broken") {
		t.Fatalf("err = %v", err)
	}
}

func nestedVec(levels int) xdr.ScVal {
	u := xdr.Uint32(0)
	v := xdr.ScVal{Type: xdr.ScValTypeScvU32, U32: &u}
	for i := 0; i < levels; i++ {
		vec := xdr.ScVec{v}
		p := &vec
		v = xdr.ScVal{Type: xdr.ScValTypeScvVec, Vec: &p}
	}
	return v
}

func entryWithArg(t testing.TB, arg xdr.ScVal) string {
	t.Helper()
	id := xdr.ContractId{1}
	entry := xdr.SorobanAuthorizationEntry{
		Credentials: xdr.SorobanCredentials{Type: xdr.SorobanCredentialsTypeSorobanCredentialsSourceAccount},
		RootInvocation: xdr.SorobanAuthorizedInvocation{Function: xdr.SorobanAuthorizedFunction{
			Type: xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeContractFn,
			ContractFn: &xdr.InvokeContractArgs{
				ContractAddress: xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract, ContractId: &id},
				FunctionName:    "f",
				Args:            []xdr.ScVal{arg},
			},
		}},
	}
	b64, err := xdr.MarshalBase64(entry)
	if err != nil {
		t.Fatal(err)
	}
	return b64
}

// TestRenderRecordsDecodeLimit: an input past the CLI's decode depth limit is
// a case whose every format records the refusal, not a rendering the CLI
// could never produce (issue #57). An input the SDK's default would also
// have decoded is used, so it is the shared limit that refuses it.
func TestRenderRecordsDecodeLimit(t *testing.T) {
	deep := entryWithArg(t, nestedVec(xdrlimit.MaxDepth))
	var probe xdr.SorobanAuthorizationEntry
	if err := xdr.SafeUnmarshalBase64(deep, &probe); err != nil {
		t.Fatalf("SDK default refused the input too: %v", err)
	}
	out, err := Render(Entry{Name: "past_limit", EntryXDR: deep})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	for _, f := range FormatsFor(Entry{EntryXDR: deep}) {
		got := string(out[f])
		if !strings.Contains(got, "decode entry: nesting exceeds the 64-level limit") {
			t.Errorf("%s = %q, want the decode-limit refusal", f, got)
		}
	}
	if !strings.HasPrefix(string(out["txt"]), "error: ") {
		t.Errorf("txt = %q, want an error: line", out["txt"])
	}
	idx, err := Index([]Entry{{Name: "past_limit", EntryXDR: deep}})
	if err != nil || !strings.Contains(string(idx), "| `past_limit` | refused |") {
		t.Fatalf("Index: err %v\n%s", err, idx)
	}
}
