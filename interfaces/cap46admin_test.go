package interfaces

import (
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"
)

// TestCAP46AdminMatchesTheCAP compares every registered admin signature,
// parameter by parameter, with CAP-46-6's own text. A signature written from
// memory fails here.
func TestCAP46AdminMatchesTheCAP(t *testing.T) {
	cap46 := rustFunctions(t, "testdata/cap-0046-06-admin-interface.rs")
	if len(cap46) != 5 {
		t.Fatalf("parsed %d functions from the CAP text, want 5", len(cap46))
	}
	// Every state-changing function in the text is registered; only the
	// admin read is left out.
	registered := map[string]bool{}
	for _, s := range CAP46Admin {
		registered[s.Function] = true
	}
	for name := range cap46 {
		if !registered[name] && name != "admin" {
			t.Errorf("CAP-46-6 declares %s, which is not registered", name)
		}
	}
	for _, s := range CAP46Admin {
		t.Run(s.Function, func(t *testing.T) {
			want, ok := cap46[s.Function]
			if !ok {
				t.Fatalf("%s is not in CAP-46-6's admin interface", s.Function)
			}
			if len(want) != len(s.Params) {
				t.Fatalf("%d params, CAP-46-6 has %d", len(s.Params), len(want))
			}
			for i, p := range s.Params {
				typ, known := sepType[want[i][1]]
				if !known {
					t.Fatalf("CAP-46-6 type %q has no ArgType", want[i][1])
				}
				if p.Name != want[i][0] || p.Type != typ {
					t.Errorf("param %d = %s %v, CAP-46-6 has %s: %s", i, p.Name, p.Type, want[i][0], want[i][1])
				}
			}
			if s.Interface != "CAP-46-6" {
				t.Errorf("interface = %q", s.Interface)
			}
		})
	}
}

// TestCAP46AdminIsNotInterpretedYet holds the scope of this registry entry:
// the signatures are data, and no admin call is interpreted until its own
// rendering lands. A signature with templates, or in Default, would let a
// call be described (and, on a derived SAC, rendered decoded) with no
// rendering rule behind it.
func TestCAP46AdminIsNotInterpretedYet(t *testing.T) {
	account := addrVal(xdr.ScAddressTypeScAddressTypeAccount)
	b := true
	boolVal := xdr.ScVal{Type: xdr.ScValTypeScvBool, B: &b}
	calls := map[string][]xdr.ScVal{
		"set_admin":      {account},
		"set_authorized": {account, boolVal},
		"mint":           {account, i128Val()},
		"clawback":       {account, i128Val()},
	}
	if len(calls) != len(CAP46Admin) {
		t.Fatalf("%d calls for %d signatures", len(calls), len(CAP46Admin))
	}
	for _, s := range CAP46Admin {
		t.Run(s.Function, func(t *testing.T) {
			if s.Summary != "" || s.AssetSummary != "" {
				t.Errorf("templates set before the rendering item: %q / %q", s.Summary, s.AssetSummary)
			}
			args := calls[s.Function]
			if got, ok := New(CAP46Admin...).Lookup(s.Function, args); !ok || got.Kind != s.Kind {
				t.Fatalf("own registry Lookup = (%q, %v), want %q", got.Kind, ok, s.Kind)
			}
			if got, ok := Default().Lookup(s.Function, args); ok {
				t.Fatalf("Default matched %s as %q", s.Function, got.Kind)
			}
		})
	}
}

// TestArgBool: set_authorized's flag matches an ScvBool and nothing else.
func TestArgBool(t *testing.T) {
	b := false
	u := xdr.Uint32(1)
	tests := []struct {
		name string
		v    xdr.ScVal
		want bool
	}{
		{"bool_false", xdr.ScVal{Type: xdr.ScValTypeScvBool, B: &b}, true},
		{"nil_arm", xdr.ScVal{Type: xdr.ScValTypeScvBool}, false},
		{"u32", xdr.ScVal{Type: xdr.ScValTypeScvU32, U32: &u}, false},
		{"void", xdr.ScVal{Type: xdr.ScValTypeScvVoid}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := typeMatches(ArgBool, tt.v); got != tt.want {
				t.Fatalf("typeMatches = %v, want %v", got, tt.want)
			}
		})
	}
}
